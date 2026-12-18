# Fuzz targets

One target per family of readers (`space_packet`, `pus_c`, `pus_a`, `cfdp_pdu`, `cfdp_tlv`, `uslp`,
`time`), one for the arithmetic of the time types (`time_math`) and one for the creators
(`create`). The first lines of `src/lib.rs` say what each reader is held to.

```sh
cargo +nightly fuzz run uslp                                   # until the first failure
cargo +nightly fuzz run uslp -- -fork=4 -ignore_crashes=1      # collects all of them
cd fuzz && cargo run --release --no-default-features --bin replay -- uslp artifacts/uslp
```

`replay` needs no libFuzzer, groups the failures by place and prints the shortest input of each.
It also runs under Miri.
