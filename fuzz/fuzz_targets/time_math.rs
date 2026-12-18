#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| spacepackets_fuzz::time_math(data));
