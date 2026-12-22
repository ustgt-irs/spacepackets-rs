# Fuzz targets

One target per family of readers (`space_packet`, `pus_c`, `pus_a`, `cfdp_pdu`, `cfdp_tlv`, `uslp`,
`encap`, `time`), one for the arithmetic of the time types (`time_math`) and one for the creators
(`creators`). The first lines of `src/lib.rs` say what the readers are held to.

```sh
just fuzz uslp                                 # until the first failure
just fuzz uslp -- -fork=4 -ignore_crashes=1    # collects all of them
just fuzz-all 60                               # every target for 60 seconds each
cd fuzz && cargo run --release --no-default-features --bin replay -- uslp artifacts/uslp
```

`replay` needs no libFuzzer, groups the failures by place and prints the shortest input of each.
It also runs under Miri.

The fuzzers run without a sanitizer, so they work on stable Rust. The crate forbids unsafe code,
which leaves little for AddressSanitizer to find. For a run with it, use
`cargo +nightly fuzz run <target>`.
