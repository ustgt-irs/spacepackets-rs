[![Crates.io](https://img.shields.io/crates/v/spacepackets)](https://crates.io/crates/spacepackets)
[![docs.rs](https://img.shields.io/docsrs/spacepackets)](https://docs.rs/spacepackets)
[![ci](https://github.com/ustgt-irs/spacepackets-rs/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/ustgt-irs/spacepackets-rs/actions/workflows/ci.yml)
[![matrix chat](https://img.shields.io/matrix/sat-rs%3Amatrix.org)](https://matrix.to/#/#sat-rs:matrix.org)

ECSS and CCSDS Spacepackets
======

This package contains generic implementations for various CCSDS
(Consultative Committee for Space Data Systems) and ECSS
(European Cooperation for Space Standardization) packet standards.

Currently, this includes the following components:

- Space Packet implementation according to
  [CCSDS Blue Book 133.0-B-2](https://ccsds.org/publications/bluebooks/entry/3264/)
- CCSDS File Delivery Protocol (CFDP) packet implementations according to
  [CCSDS Blue Book 727.0-B-5](https://ccsds.org/publications/bluebooks/entry/3151/)
- PUS Telecommand and PUS Telemetry implementation according to the
  [ECSS-E-ST-70-41C standard](https://ecss.nl/standard/ecss-e-st-70-41c-space-engineering-telemetry-and-telecommand-packet-utilization-15-april-2016/).
- CUC (CCSDS Unsegmented Time Code) implementation according to
  [CCSDS 301.0-B-4 3.2](https://ccsds.org/publications/bluebooks/entry/3147/)
- CDS (CCSDS Day Segmented Time Code) implementation according to
  [CCSDS 301.0-B-4 3.3](https://ccsds.org/publications/bluebooks/entry/3147/)
- Some helper types to support ASCII timecodes as specified in
  [CCSDS 301.0-B-4 3.5](https://ccsds.org/publications/bluebooks/entry/3147/)

# Robustness

This library parses standardized data structures from arbitrary byte streams. The parsers return
an error for invalid data and should never panic. This is tested with unit tests and an extensive
fuzzing test suite, which also runs regularly in CI. The fuzz targets are inside the
[`fuzz`](fuzz) folder.

A few APIs panic for invalid arguments, for example some time constructors and the arithmetic
operators of the time types. Their documentation states this, and most of them have a checked
variant.

The library does not use unsafe code. `#![forbid(unsafe_code)]` enforces this.

# Features

`spacepackets` supports various runtime environments and is also suitable for `no_std` environments.

## Default features

 - [`std`](https://doc.rust-lang.org/std/): Enables functionality relying on the standard library.
 - [`alloc`](https://doc.rust-lang.org/alloc/): Enables features which operate on containers
   like [`alloc::vec::Vec`](https://doc.rust-lang.org/beta/alloc/vec/struct.Vec.html).
   Enabled by the `std` feature.

## Optional Features

 - [`serde`](https://serde.rs/): Adds `serde` support for most types by adding `Serialize` and `Deserialize` `derive`s
 - [`chrono`](https://crates.io/crates/chrono): Add basic support for the `chrono` time library.
 - [`timelib`](https://crates.io/crates/time): Add basic support for the `time` time library.
 - [`defmt`](https://defmt.ferrous-systems.com/): Add support for the `defmt` by adding the
   [`defmt::Format`](https://defmt.ferrous-systems.com/format) derive on many types.
 - [`portable-atomic`](https://github.com/taiki-e/portable-atomic): Basic support for `portable-atomic`
   crate in addition to the support for core atomic types. This support requires atomic CAS support
   enabled in the portable atomic crate.
 - `crc-slicing`: Computes the CRC-16 of all packets, PDUs and frames with 16 tables (8 KiB) on
   64-bit targets and 4 tables (2 KiB) on others, instead of one table (512 bytes). This is about
   3 to 7 times as fast and gives the same checksums.

# Examples

You can check the [documentation](https://docs.rs/spacepackets) of individual modules for various
usage examples.

# Coverage

Coverage can be generated using [`llvm-cov`](https://github.com/taiki-e/cargo-llvm-cov). If you have not done so
already, install the tool:

```sh
cargo +stable install cargo-llvm-cov --locked
```

After this, you can run `cargo llvm-cov nextest` to run all the tests and display coverage.

# Benchmarks

`bench/` measures, with [`criterion`](https://github.com/bheisler/criterion.rs), how many bytes or
packets per second the packet paths take: CRC-16, space packets, PUS TM and TC, CFDP file data and
directive PDUs, writing and reading each. It is a crate of its own, so that `criterion` is no
dependency of this one.

```sh
cd bench
cargo bench                                                  # all of them
cargo bench -- cfdp/file_data                                # those whose names contain this
cargo bench -- --save-baseline main                          # keep a run as baseline `main`
cargo bench -- --baseline main                               # compare with it
cargo bench --features crc-slicing -- --baseline main        # what the feature changes
```

The report is in `bench/target/criterion/report/index.html`. `just bench-profile <filter>` records
the benchmarks of the filter with `perf`.

# Miri

You can run the [`miri`](https://github.com/rust-lang/miri) tool on this library to check for
undefined behaviour (UB). This library does not use use any `unsafe` code blocks, but `miri` could
still catch UB from used libraries.

```sh
cargo +nightly miri nextest run --all-features
```
